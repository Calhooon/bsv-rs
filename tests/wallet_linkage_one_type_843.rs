//! #843, the wallet's linkage types: each of the four key-linkage records is
//! declared once. `RevealCounterpartyKeyLinkageArgs` and
//! `RevealSpecificKeyLinkageArgs` are the wallet interface's (the reference's
//! `Wallet.interfaces.ts:693-714` at `ts-stack@edf6e03`, `:720-741` at
//! `57c5f130`: the keys, then `privileged` and `privilegedReason`), and the
//! two results are `wallet::types`' (`:719-744`, `:746-771`: the flat JSON
//! record). `ProtoWallet`'s own two methods take and answer them, as the
//! reference's `ProtoWallet.revealCounterpartyKeyLinkage` and
//! `revealSpecificKeyLinkage` take and answer the interface's types
//! (`ProtoWallet.ts:178-181,217-220`).
//!
//! No vector, no network. The bytes that do not move are pinned by tests
//! that were green before the change and stay green: the JSON by
//! `tests/wallet_http_json_shapes_105.rs`, the wire by
//! `tests/wire_linkage_calls_406.rs`, both entry points' answers against the
//! reference's recordings by `tests/wallet_proto_args_420.rs` and
//! `tests/wallet_specific_linkage_427.rs`.
#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::error::WalletRefusalClass;
use bsv_rs::primitives::{PrivateKey, PublicKey};
use bsv_rs::wallet::{
    Counterparty, KeyLinkageResult, ProtoWallet, Protocol, RevealCounterpartyKeyLinkageArgs,
    RevealCounterpartyKeyLinkageResult, RevealSpecificKeyLinkageArgs,
    RevealSpecificKeyLinkageResult, SecurityLevel, WalletInterface,
};
use bsv_rs::Error;
use serde_json::Value;

fn key(n: u8) -> PrivateKey {
    PrivateKey::from_hex(&format!("{n:064x}")).unwrap()
}

fn parties() -> (ProtoWallet, PublicKey, PublicKey) {
    (
        ProtoWallet::new(Some(key(9))),
        key(10).public_key(),
        key(11).public_key(),
    )
}

fn by_trait<T>(future: impl std::future::Future<Output = bsv_rs::Result<T>>) -> bsv_rs::Result<T> {
    futures::executor::block_on(future)
}

/// The keys of a JSON object, in the order written.
fn members(value: &Value) -> Vec<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

/// One argument record goes to both entry points, and both answer one
/// result record: the inherent answer is handed to a function that takes
/// the trait's answer. Compile-RED before the change (two argument types,
/// two result types).
#[test]
fn both_entry_points_take_one_argument_record_and_answer_one_result_843() {
    fn flat(result: &RevealCounterpartyKeyLinkageResult) -> &KeyLinkageResult {
        &result.linkage
    }
    let (wallet, counterparty, verifier) = parties();
    let args = RevealCounterpartyKeyLinkageArgs::new(counterparty.clone(), verifier.clone());
    let own: RevealCounterpartyKeyLinkageResult = wallet
        .reveal_counterparty_key_linkage(args.clone())
        .unwrap();
    let theirs: RevealCounterpartyKeyLinkageResult = by_trait(
        WalletInterface::reveal_counterparty_key_linkage(&wallet, args, None),
    )
    .unwrap();
    for result in [&own, &theirs] {
        assert_eq!(flat(result).prover, wallet.identity_key());
        assert_eq!(flat(result).verifier, verifier);
        assert_eq!(flat(result).counterparty, counterparty);
        assert_ne!(flat(result).encrypted_linkage, <[u8; 0]>::default());
        assert_ne!(flat(result).encrypted_linkage_proof, <[u8; 0]>::default());
    }

    let protocol = Protocol::new(SecurityLevel::App, "linkage test");
    let args = RevealSpecificKeyLinkageArgs::new(
        Counterparty::Other(counterparty.clone()),
        verifier.clone(),
        protocol.clone(),
        "linkage-1",
    );
    let own: RevealSpecificKeyLinkageResult =
        wallet.reveal_specific_key_linkage(args.clone()).unwrap();
    let theirs: RevealSpecificKeyLinkageResult = by_trait(
        WalletInterface::reveal_specific_key_linkage(&wallet, args, None),
    )
    .unwrap();
    for result in [&own, &theirs] {
        assert_eq!(result.linkage.prover, wallet.identity_key());
        assert_eq!(result.linkage.verifier, verifier);
        assert_eq!(result.linkage.counterparty, counterparty);
        assert_eq!(result.protocol.protocol_name, protocol.protocol_name);
        assert_eq!(result.key_id, "linkage-1");
        assert_eq!(result.proof_type, 0);
    }
    // One record: both answers write the same members (the ciphertexts
    // differ, each under its own nonce).
    assert_eq!(
        members(&serde_json::to_value(&own).unwrap()),
        members(&serde_json::to_value(&theirs).unwrap())
    );
}

/// The inherent answer is the interface's JSON record: flat, the reference's
/// member names, the keys as compressed hex, the bytes as arrays of numbers.
#[test]
fn the_inherent_answer_writes_the_interfaces_json_843() {
    let (wallet, counterparty, verifier) = parties();
    let own = wallet
        .reveal_counterparty_key_linkage(RevealCounterpartyKeyLinkageArgs::new(
            counterparty.clone(),
            verifier.clone(),
        ))
        .unwrap();
    let json = serde_json::to_value(&own).unwrap();
    assert_eq!(
        members(&json),
        [
            "counterparty",
            "encryptedLinkage",
            "encryptedLinkageProof",
            "prover",
            "revelationTime",
            "verifier"
        ]
    );
    assert_eq!(json["prover"], wallet.identity_key_hex());
    assert_eq!(json["verifier"], verifier.to_hex());
    assert_eq!(json["counterparty"], counterparty.to_hex());
    assert!(json["encryptedLinkage"][0].is_u64());
    let back: RevealCounterpartyKeyLinkageResult = serde_json::from_value(json).unwrap();
    assert_eq!(back.revelation_time, own.revelation_time);

    let own = wallet
        .reveal_specific_key_linkage(RevealSpecificKeyLinkageArgs::new(
            Counterparty::Self_,
            verifier,
            Protocol::new(SecurityLevel::App, "linkage test"),
            "linkage-1",
        ))
        .unwrap();
    let json = serde_json::to_value(&own).unwrap();
    assert_eq!(
        members(&json),
        [
            "counterparty",
            "encryptedLinkage",
            "encryptedLinkageProof",
            "keyID",
            "proofType",
            "protocolID",
            "prover",
            "verifier"
        ]
    );
    // `self` resolves to the prover's own key (#427), in the inherent answer too.
    assert_eq!(json["counterparty"], wallet.identity_key_hex());
    assert_eq!(json["protocolID"], serde_json::json!([1, "linkage test"]));
    assert_eq!(json["keyID"], "linkage-1");
    assert_eq!(json["proofType"], 0);
}

/// The inherent call judges `privileged` and `privileged_reason` itself, in
/// the words and the class the trait call answers (the reference's
/// `validateRevealCounterpartyKeyLinkageArgs` and its specific twin run
/// inside `ProtoWallet`'s own methods). Compile-RED before the change: the
/// inherent arguments had no such members.
#[test]
fn the_inherent_call_judges_privilege_as_the_trait_call_does_843() {
    let (wallet, counterparty, verifier) = parties();
    let cases: [(Option<bool>, Option<&str>, bool); 5] = [
        (None, None, true),
        (Some(false), None, true),
        (Some(true), Some("a reason of some length"), true),
        (Some(true), None, false),
        (None, Some("no"), false),
    ];
    for (privileged, reason, accepted) in cases {
        let args = RevealCounterpartyKeyLinkageArgs {
            counterparty: counterparty.clone(),
            verifier: verifier.clone(),
            privileged,
            privileged_reason: reason.map(str::to_string),
        };
        let own = wallet.reveal_counterparty_key_linkage(args.clone());
        let theirs = by_trait(WalletInterface::reveal_counterparty_key_linkage(
            &wallet, args, None,
        ));
        assert_eq!(own.is_ok(), accepted, "{privileged:?} {reason:?}");
        assert_eq!(theirs.is_ok(), accepted, "{privileged:?} {reason:?}");
        if !accepted {
            let (own, theirs) = (own.unwrap_err(), theirs.unwrap_err());
            assert_eq!(own, theirs);
            assert!(
                matches!(
                    own,
                    Error::WalletRefusal {
                        class: WalletRefusalClass::InvalidParameter,
                        ..
                    }
                ),
                "{own:?}"
            );
        }

        let args = RevealSpecificKeyLinkageArgs {
            counterparty: Counterparty::Self_,
            verifier: verifier.clone(),
            protocol_id: Protocol::new(SecurityLevel::App, "linkage test"),
            key_id: "linkage-1".to_string(),
            privileged,
            privileged_reason: reason.map(str::to_string),
        };
        let own = wallet.reveal_specific_key_linkage(args.clone());
        let theirs = by_trait(WalletInterface::reveal_specific_key_linkage(
            &wallet, args, None,
        ));
        assert_eq!(own.is_ok(), accepted, "{privileged:?} {reason:?}");
        assert_eq!(theirs.is_ok(), accepted, "{privileged:?} {reason:?}");
        if !accepted {
            assert_eq!(own.unwrap_err(), theirs.unwrap_err());
        }
    }
}

/// The Migration lines of the change, run: one name by every path, the
/// constructor for the two keys alone, the result's members where they are.
#[test]
fn the_migration_lines_compile_and_answer_843() {
    // One type by the three paths that named two before.
    fn one<T>(_: &T, _: &T) {}
    let (wallet, counterparty, verifier) = parties();
    let by_module: bsv_rs::wallet::interface::RevealCounterpartyKeyLinkageArgs =
        RevealCounterpartyKeyLinkageArgs::new(counterparty, verifier.clone());
    let by_alias: bsv_rs::wallet::WalletRevealCounterpartyArgs = by_module.clone();
    one(&by_module, &by_alias);
    let specific: bsv_rs::wallet::WalletRevealSpecificArgs = RevealSpecificKeyLinkageArgs::new(
        Counterparty::Anyone,
        verifier,
        Protocol::new(SecurityLevel::App, "linkage test"),
        String::from("k"),
    );
    assert_eq!(specific.privileged, None);
    assert_eq!(specific.privileged_reason, None);
    assert_eq!(by_alias.privileged, None);

    // Before: `result.prover` (hex text), `result.encrypted_linkage`.
    let result = wallet.reveal_counterparty_key_linkage(by_alias).unwrap();
    let prover: String = result.linkage.prover.to_hex();
    let linkage: Vec<u8> = result.linkage.encrypted_linkage;
    assert_eq!(prover, wallet.identity_key_hex());
    assert_ne!(linkage, <[u8; 0]>::default());

    // Before: `result.protocol_id`, `result.counterparty` (hex text).
    let result = wallet.reveal_specific_key_linkage(specific).unwrap();
    let protocol: Protocol = result.protocol;
    let counterparty: String = result.linkage.counterparty.to_hex();
    assert_eq!(protocol.protocol_name, "linkage test");
    // `anyone` resolves to the key of the scalar 1 (#427).
    assert_eq!(counterparty, key(1).public_key().to_hex());
}

/// The four enums this change decided closed stay matchable without a
/// wildcard arm from outside the crate: `wallet::Network`,
/// `wallet::QueryMode`, and under their features `overlay::Protocol` and
/// `compat::bip32::Network` (each a row of `CLOSED_ENUMS` in
/// `tests/arch_non_exhaustive_843d.rs` with the reference's lines). A pin
/// of the unchanged shape: green before and after; it stops compiling when
/// one takes `#[non_exhaustive]`.
#[test]
fn the_four_closed_enums_match_without_a_wildcard_arm_843() {
    use bsv_rs::wallet::{Network, QueryMode};
    let network = |n: Network| match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
    };
    let mode = |m: QueryMode| match m {
        QueryMode::Any => "any",
        QueryMode::All => "all",
    };
    assert_eq!(network(Network::default()), "mainnet");
    assert_eq!(network(Network::Testnet), "testnet");
    assert_eq!(mode(QueryMode::default()), "any");
    assert_eq!(mode(QueryMode::All), "all");
    #[cfg(feature = "overlay")]
    {
        use bsv_rs::overlay::Protocol;
        let name = |p: Protocol| match p {
            Protocol::Ship => "SHIP",
            Protocol::Slap => "SLAP",
        };
        assert_eq!(name(Protocol::Ship), "SHIP");
        assert_eq!(name(Protocol::Slap), "SLAP");
    }
    #[cfg(feature = "compat")]
    {
        use bsv_rs::compat::bip32::Network;
        let name = |n: Network| match n {
            Network::Mainnet => "xprv",
            Network::Testnet => "tprv",
        };
        assert_eq!(name(Network::Mainnet), "xprv");
        assert_eq!(name(Network::Testnet), "tprv");
    }
}
